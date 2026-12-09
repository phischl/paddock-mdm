-- The partial indexes of the attention kinds fleetd_silent and agent_binary_changed (PDK-1122e; plan M5a amendment
-- 2026-12-09 i, I-3 decisions 3 and 4). They keep both branches of the attention view, and the existing
-- agent_not_running branch, from scanning device_inventory_ref or inventory_policy_result of all devices: each holds
-- only the marked rows, led by the organization so a branch reads only its own organization's rows, with the device
-- second for the device-driven nested loop the planner chooses without statistics.
-- The third index replaces inventory_policy_result_org_idx of 00149 (plan M5a amendment 2026-12-09 j, J-2.1): with
-- passing as its second column the baseline_failed branch reads only the organization's failing results, and the
-- deletion's lookups by organization (plan M17 amendment q) still use its first column. An index led by
-- organization_id alone would stay next to it as a trap without statistics, so it is dropped.
-- Built concurrently, outside a transaction, because inventory_policy_result holds devices x policies rows and a plain
-- build would block the inventory round's writes. A build that fails leaves an INVALID index and goose does not record
-- the version; the re-run drops that leftover and builds it again. A valid index of the new names never exists before
-- this migration, so those drops remove only a failed attempt. Forward-only: there is no Down migration.
-- +goose NO TRANSACTION
-- +goose Up
DROP INDEX CONCURRENTLY IF EXISTS device_inventory_ref_fleet_silent_idx;
CREATE INDEX CONCURRENTLY device_inventory_ref_fleet_silent_idx
  ON device_inventory_ref (organization_id, device_id) WHERE fleet_silent_reported_at IS NOT NULL;
DROP INDEX CONCURRENTLY IF EXISTS inventory_policy_result_alerted_idx;
CREATE INDEX CONCURRENTLY inventory_policy_result_alerted_idx
  ON inventory_policy_result (organization_id, device_id) WHERE alerted_at IS NOT NULL;
DROP INDEX CONCURRENTLY IF EXISTS inventory_policy_result_org_passing_idx;
CREATE INDEX CONCURRENTLY inventory_policy_result_org_passing_idx
  ON inventory_policy_result (organization_id, passing);
DROP INDEX CONCURRENTLY IF EXISTS inventory_policy_result_org_idx;

-- +goose Down
