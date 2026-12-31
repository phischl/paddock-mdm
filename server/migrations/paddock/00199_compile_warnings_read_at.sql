-- The order of compile warning writes at one bundle_seq (ticket PDK-923, plan M22 decision 91). Two compiles of an
-- organization can see the same bundle_seq when the bundle content does not change, while their warnings differ (an
-- audience shrinks below the bundle limit, a configuration grows past MaxEnvelopeBytes). The compiler stamps
-- clock_timestamp() at the start of a compile's snapshot read and stores it here with the warnings; under the
-- LockDeviceBundleSeq row lock it skips the write of a compile whose stamp is older than the stored one. Publishing a
-- bundle clears it, so the stamp orders only writes of the same bundle_seq. device keeps its tenant policy, which
-- covers the column. Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE device ADD COLUMN compile_warnings_read_at timestamptz;
GRANT UPDATE (compile_warnings_read_at) ON device TO paddock_compiler;

-- +goose Down
