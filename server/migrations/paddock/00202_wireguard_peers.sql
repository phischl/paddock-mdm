-- WireGuard peers (PDK-1345, plan M22 decisions 49 to 58 and §6.3, ADR 0066): the hand-over records whether it gave
-- the device's VPN profiles a new key (decision 55). The peer table itself is PDK-1187's (00200) in its final shape.
-- Forward-only: there is no Down migration.
-- +goose Up

ALTER TABLE device_handover ADD COLUMN rotated_vpn_keys boolean NOT NULL DEFAULT false;

-- The worker weighs the keys of a check-in (decision 50): it reads the audience and the address pool of a profile
-- under the organization's context. Read only; the worker never writes a profile.
GRANT SELECT ON network_wireguard_profile TO paddock_worker;
ALTER POLICY tenant ON network_wireguard_profile TO paddock_api, paddock_compiler, paddock_worker;

-- +goose Down
