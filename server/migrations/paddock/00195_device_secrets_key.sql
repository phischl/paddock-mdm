-- The device encryption key (PDK-1185, plan M22 decision 17, ADR 0063): the public half of the X25519 key the agent
-- creates in /var/lib/paddock/identity/enc.key and reports in the check-in, to which the compiler seals configuration
-- secrets. secrets_key_updated_at is the receive time of the check-in that reported the stored key, so an older
-- heartbeat never replaces a newer key. The columns are covered by the table-level grants of device (the worker
-- role updates them, the compiler reads them). Forward-only: there is no Down migration.
-- +goose Up
ALTER TABLE device ADD COLUMN secrets_public_key bytea CHECK (octet_length(secrets_public_key) = 32),
  ADD COLUMN secrets_key_updated_at timestamptz;

-- +goose Down
